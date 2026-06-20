#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SYSTEME NDR INTELLIGENT & SOAR - PFE 2026
"""

import json
import time
import os
import requests
import urllib3
from collections import defaultdict
from datetime import datetime
import traceback
import socket
import re

import numpy as np
from sklearn.ensemble import IsolationForest

urllib3.disable_warnings()

# ================== CONFIGURATION ==================
OPENSEARCH_URL  = "https://127.0.0.1:9200"
OPENSEARCH_USER = "admin"
OPENSEARCH_PASS = "j.psEOsqYG9rTLpn6n+O4NpwIyPUaWmf"

OLLAMA_URL   = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "mistral"

THEHIVE_URL     = "http://10.0.3.100:9000"
THEHIVE_API_KEY = "zv9+WhH0zq01ptW2CXwK8FWpVpQNBC26"

TELEGRAM_BOT_TOKEN = "8790338707:AAEzt1RbAne8-jUoKbBQSmaK3Dtr1nlq-5U"
TELEGRAM_CHAT_ID   = "1560556978"

LOG_DIR           = "/var/log/ndr-agent"
MEMOIRE_RL_FILE   = f"{LOG_DIR}/memoire_rl.json"
ALERTES_VUES_FILE = f"{LOG_DIR}/alertes_vues.json"
POSITIONS_FILE    = f"{LOG_DIR}/zeek_positions.json"
SEUILS_FILE       = f"{LOG_DIR}/adaptive_thresholds.json"
DATASET_FILE      = f"{LOG_DIR}/feedback_dataset.jsonl"
WARMUP_FILE       = f"{LOG_DIR}/warmup_state.json"
AUTH_LOG          = "/var/log/auth.log"

os.makedirs(LOG_DIR, exist_ok=True)

# ================== PFSENSE BLOCAGE ==================
PFSENSE_URL     = "https://10.0.1.1"
PFSENSE_API_KEY = "ed53abaf4c84f87be6d2caa60c54c0cd"
PFSENSE_ALIAS   = "NDR_BLOCKED_IPS"
IPS_BLOQUEES    = set()
IPS_BLOQUEES_FILE = f"{LOG_DIR}/ips_bloquees_session.json"

def charger_ips_bloquees():
    try:
        with open(IPS_BLOQUEES_FILE) as f:
            return set(json.load(f))
    except:
        return set()

def sauvegarder_ips_bloquees():
    try:
        with open(IPS_BLOQUEES_FILE, 'w') as f:
            json.dump(list(IPS_BLOQUEES), f)
    except:
        pass

# ================== RESEAUX & SEUILS ==================
RESEAUX_INTERNES     = ["10.0.1.", "10.0.2.", "10.0.3.", "20.0.1."]
WHITELIST_ADMIN      = ["127.0.0.1", "10.0.3.100"]
PORTS_EXCLUS_FLOOD   = {"53", "80", "443", "123", "67", "68", "137", "138", "139", "445", "5355"}
ETATS_ZEEK_ECHEC_SSH = {"S0", "REJ", "RSTO", "RSTR", "RSTOS0"}

FICHIERS_ZEEK = [
    "/opt/zeek/logs/current/conn.log",
]

# lateral_machines aligné à 15 (cohérent avec le fallback dans zeek_analyser)
SEUILS_DEFAULT = {
    "ports_scan":        20,
    "ssh_brute":         50,
    "rdp_brute":          5,
    "flood_connexions":  800,
    "lateral_machines":  15,
    "exfil_bytes":       10000000,
}

WARMUP_CYCLES_REQUIS = 3
TYPES_SANS_WARMUP = {"SCAN_PORTS", "BRUTE_FORCE_SSH", "BRUTE_FORCE_RDP",
                     "LATERAL_MOVEMENT", "EXFILTRATION", "ANOMALIE_ML_UEBA"}
NIVEAUX_ORDRE = ["FAIBLE", "MOYEN", "ELEVE", "CRITIQUE"]

SIGNATURES_NORMALES    = ["ET INFO", "CONNECTION TEST", "WINDOWS UPDATE", "NTP", "DHCP", "DNS QUERY", "ICMP", "ARP"]
SIGNATURES_DANGEREUSES = ["SCAN", "EXPLOIT", "BRUTE", "ATTACK", "MALWARE", "RANSOMWARE", "C2", "EXFIL", "LATERAL"]

# ================== FONCTIONS DE BASE ==================
def charger_seuils():
    if os.path.exists(SEUILS_FILE):
        try:
            with open(SEUILS_FILE) as f:
                return json.load(f)
        except:
            pass
    return dict(SEUILS_DEFAULT)

def sauvegarder_seuils(s):
    try:
        with open(SEUILS_FILE, 'w') as f:
            json.dump(s, f, indent=2)
    except:
        pass

SEUILS_UEBA = charger_seuils()

def charger_warmup():
    try:
        with open(WARMUP_FILE) as f:
            return json.load(f)
    except:
        return {"cycles_completes": 0, "warmup_termine": False}

def sauvegarder_warmup(e):
    try:
        with open(WARMUP_FILE, 'w') as f:
            json.dump(e, f)
    except:
        pass

def incrementer_warmup():
    e = charger_warmup()
    e["cycles_completes"] += 1
    if e["cycles_completes"] >= WARMUP_CYCLES_REQUIS:
        e["warmup_termine"] = True
    sauvegarder_warmup(e)
    return e

def est_ipv6_local(ip):
    s = str(ip).lower().strip()
    return s.startswith("fe80:") or s == "::1" or s.startswith("fc00:") or s.startswith("fd")

def filtre_reduction_faux_positifs(alerte, signature):
    src_ip = alerte.get('src_ip', '') if isinstance(alerte, dict) else ''
    if src_ip in WHITELIST_ADMIN:
        print("  [Filtre-0] IP Whitelist -> IGNORE")
        return "IGNORER"
    severite = alerte.get('alert', {}).get('severity') if isinstance(alerte, dict) else None
    sig_upper = signature.upper()
    if severite and severite >= 2:
        for m in SIGNATURES_DANGEREUSES:
            if m in sig_upper:
                return None
        # On ignore silencieusement les alertes de sévérité ≥ 2 sans mot-clé dangereux
        return "IGNORER"
    for m in SIGNATURES_DANGEREUSES:
        if m in sig_upper:
            return None
    for m in SIGNATURES_NORMALES:
        if m in sig_upper:
            print("  [Filtre-3] Signature normale -> FAIBLE")
            return "FAIBLE"
    return None

def filtre_zeek_anomalie(anomalie, warmup_termine, nb_ips_ml):
    src_ip = anomalie.get('src_ip', '')
    atype  = anomalie.get('type', '')
    if est_ipv6_local(src_ip) or src_ip in WHITELIST_ADMIN:
        return True
    if atype in TYPES_SANS_WARMUP:
        return False
    if not warmup_termine:
        return True
    if atype == "ANOMALIE_ML_UEBA" and nb_ips_ml < 10:
        return True
    return False

# ================== MEMOIRE RLHF ==================
def charger_memoire():
    defaut = {
        "regles_apprises": [],
        "score_total": 0,
        "confirmations": 0,
        "corrections": 0,
        "precision_pct": 0.0,
        "vrais_positifs": 0,
        "faux_positifs": 0,
        "historique": []
    }
    try:
        with open(MEMOIRE_RL_FILE, encoding='utf-8') as f:
            m = json.load(f)
        for k, v in defaut.items():
            if k not in m:
                m[k] = v
        return m
    except:
        return defaut

def sauvegarder_memoire(m):
    vp, fp = m.get("vrais_positifs", 0), m.get("faux_positifs", 0)
    if vp + fp > 0:
        m["precision_pct"] = round(vp / (vp + fp) * 100, 1)
    try:
        with open(MEMOIRE_RL_FILE, 'w', encoding='utf-8') as f:
            json.dump(m, f, indent=2, ensure_ascii=False)
    except:
        pass

def construire_contexte_rl(m):
    if not m["regles_apprises"]:
        return ""
    ctx = "\n# REGLES APPRISES (RLHF) :\n"
    for r in m["regles_apprises"][-15:]:
        ctx += f"- {r}\n"
    return ctx

def appliquer_feedback_rl(signature, atype, niveau_ia, niveau_correct, m):
    global SEUILS_UEBA
    if niveau_ia == niveau_correct:
        m["confirmations"] += 1
        m["vrais_positifs"] += 1
        m["score_total"] += 1
    else:
        m["corrections"] += 1
        m["faux_positifs"] += 1
        m["score_total"] -= 1
        if atype == "SCAN_PORTS":
            SEUILS_UEBA["ports_scan"] = min(SEUILS_UEBA["ports_scan"] + 5, 200)
        elif atype == "BRUTE_FORCE_SSH":
            SEUILS_UEBA["ssh_brute"] = min(SEUILS_UEBA["ssh_brute"] + 10, 500)
        sauvegarder_seuils(SEUILS_UEBA)
    regle = f"'{signature[:40]}' -> {niveau_correct} est CORRECT"
    if regle not in m["regles_apprises"]:
        m["regles_apprises"].append(regle)
        m["regles_apprises"] = m["regles_apprises"][-20:]
    m["historique"].append({
        "timestamp": datetime.utcnow().isoformat(),
        "signature": signature[:60],
        "niveau_ia": niveau_ia,
        "niveau_correct": niveau_correct,
        "correct": (niveau_ia == niveau_correct)
    })
    if len(m["historique"]) > 1000:
        m["historique"] = m["historique"][-1000:]
    sauvegarder_memoire(m)

    try:
        with open(DATASET_FILE, "a") as f:
            f.write(json.dumps({
                "timestamp": datetime.utcnow().isoformat(),
                "type": atype,
                "signature": signature[:60],
                "niveau_ia": niveau_ia,
                "niveau_correct": niveau_correct,
                "resultat": "CORRECT" if niveau_ia == niveau_correct else "FAUX_POSITIF"
            }) + "\n")
    except:
        pass

# ================== VERIFICATION AUTH SSH ==================
def verifier_auth_ssh(src_ip):
    try:
        if not os.path.exists(AUTH_LOG):
            return False
        with open(AUTH_LOG, errors="ignore") as f:
            lignes = f.readlines()[-1000:]
        count = sum(1 for l in lignes if src_ip in l and
                    any(x in l for x in ["Failed password", "Invalid user", "authentication failure"]))
        return count >= 3
    except:
        return False

# ================== COLLECTE SURICATA / WAZUH ==================
def get_alertes_vues():
    try:
        with open(ALERTES_VUES_FILE) as f:
            return json.load(f)
    except:
        return []

def sauvegarder_vues(vues):
    try:
        with open(ALERTES_VUES_FILE, 'w') as f:
            json.dump(vues[-1000:], f)
    except:
        pass

def opensearch_query(index, query, vues):
    try:
        r = requests.post(f"{OPENSEARCH_URL}/{index}/_search", json=query,
                          auth=(OPENSEARCH_USER, OPENSEARCH_PASS),
                          verify=False, timeout=10)
        if r.status_code != 200:
            print(f"  [OpenSearch] Erreur {r.status_code} sur {index} : {r.text[:200]}")
            return []
        nouvelles = []
        for h in r.json().get("hits", {}).get("hits", []):
            if h["_id"] not in vues:
                nouvelles.append(h["_source"])
                vues.append(h["_id"])
        return nouvelles
    except Exception as e:
        print(f"  [OpenSearch] Exception sur {index} : {e}")
        return []

def get_suricata_et_wazuh(nb=3):
    """
    Charge les alertes_vues UNE seule fois et les partage entre Suricata et Wazuh
    pour éviter la race condition (écrasement mutuel des IDs vus).
    """
    vues = get_alertes_vues()

    # Suricata - index fixe
    index_suricata = "suricata-alerts"
    query_suricata = {
        "size": nb,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"must": [{"term": {"event_type": "alert"}}]}}
    }
    alertes_suricata = opensearch_query(index_suricata, query_suricata, vues)

    # Wazuh - index fixe
    index_wazuh = "wazuh-alerts-4.x"
    query_wazuh = {
        "size": nb,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"range": {"rule.level": {"gte": 7}}},
                    {"range": {"timestamp": {"gte": "now-5m"}}}
                ],
                "must_not": [{"term": {"rule.groups": "zeek"}}]
            }
        }
    }
    alertes_wazuh = opensearch_query(index_wazuh, query_wazuh, vues)

    sauvegarder_vues(vues)
    return alertes_suricata, alertes_wazuh

# ================== ZEEK ==================
def zeek_positions():
    try:
        with open(POSITIONS_FILE) as f:
            return json.load(f)
    except:
        return {}

def zeek_lire_conn_log(fichier, nb=5000):
    connexions = []
    positions  = zeek_positions()
    pos_act    = positions.get(fichier, 0)
    try:
        taille = os.path.getsize(fichier)
        if taille < pos_act:
            pos_act = 0
            print(f"  [Zeek] Rotation détectée - lecture depuis le début")
        if taille == pos_act:
            return []
        with open(fichier, 'r', errors='ignore') as f:
            f.seek(pos_act)
            lignes = f.readlines()
            nouvelle_pos = f.tell()
        if lignes:
            positions[fichier] = nouvelle_pos
            with open(POSITIONS_FILE, 'w') as f:
                json.dump(positions, f)
            print(f"  [Zeek] {len(lignes)} ligne(s) lues - position: {pos_act} → {nouvelle_pos}")
        for ligne in lignes:
            if not ligne.strip() or ligne.startswith('#'):
                continue
            try:
                conn = json.loads(ligne.strip())
                connexions.append(conn)
            except:
                pass
        if len(connexions) > nb:
            print(f"  [Zeek] {len(connexions)} connexions - limitation à {nb}")
            connexions = connexions[-nb:]
    except Exception as e:
        print(f"  [Zeek] Erreur lecture {fichier}: {e}")
    return connexions

def zeek_analyser(connexions):
    ports_par_ip      = defaultdict(set)
    conn_par_ip       = defaultdict(int)
    total_conn_par_ip = defaultdict(int)
    ssh_echecs        = defaultdict(int)
    bytes_ip          = defaultdict(int)
    uids_vus          = set()
    machines_par_ip   = defaultdict(set)

    for c in connexions:
        src  = c.get("id.orig_h", "")
        dst  = c.get("id.resp_h", "")
        port = str(c.get("id.resp_p", ""))
        uid  = c.get("uid", "")
        etat = c.get("conn_state", "")

        if not src or not dst or src in WHITELIST_ADMIN:
            continue
        if est_ipv6_local(src) or est_ipv6_local(dst):
            continue
        if uid and uid in uids_vus:
            continue
        if uid:
            uids_vus.add(uid)

        total_conn_par_ip[src] += 1
        ports_par_ip[src].add(port)
        if port not in PORTS_EXCLUS_FLOOD:
            conn_par_ip[src] += 1

        if port == "22" and etat in ETATS_ZEEK_ECHEC_SSH:
            ssh_echecs[(src, dst)] += 1

        if not any(dst.startswith(r) for r in RESEAUX_INTERNES):
            bytes_ip[src] += int(c.get("orig_bytes", 0) or 0)

        if src != dst:
            machines_par_ip[src].add(dst)

    anomalies  = []
    toutes_ips = list(set(ports_par_ip.keys()) | set(conn_par_ip.keys()))

    # Isolation Forest (seuil minimal à 3 pour les tests, 7 en production)
    if len(toutes_ips) >= 7:
        donnees_ml    = [[conn_par_ip[ip], len(ports_par_ip[ip])] for ip in toutes_ips]
        contamination = max(0.01, min(0.05, 1.0 / len(donnees_ml)))
        model = IsolationForest(contamination=contamination, random_state=42)
        preds = model.fit_predict(np.array(donnees_ml))
        for i, p in enumerate(preds):
            if p == -1:
                anomalies.append({
                    "type":        "ANOMALIE_ML_UEBA",
                    "src_ip":      toutes_ips[i],
                    "dst_ip":      "multiple",
                    "valeur":      donnees_ml[i][0],
                    "seuil":       0,
                    "niveau":      "ELEVE",
                    "mitre":       "T1046",
                    "description": f"Comportement ML anormal : {donnees_ml[i][0]} connexions, {donnees_ml[i][1]} ports."
                })

    # SCAN_PORTS
    for ip, ports in ports_par_ip.items():
        nb = len(ports)
        if nb > SEUILS_UEBA["ports_scan"]:
            if nb >= 100:
                niv = "CRITIQUE"
            elif nb >= 50:
                niv = "ELEVE"
            else:
                niv = "MOYEN"
            anomalies.append({
                "type":        "SCAN_PORTS",
                "src_ip":      ip,
                "dst_ip":      "multiple",
                "valeur":      nb,
                "seuil":       SEUILS_UEBA["ports_scan"],
                "niveau":      niv,
                "mitre":       "T1046",
                "description": f"{ip} a scanné {nb} ports différents - Reconnaissance réseau ({niv})"
            })

    # BRUTE_FORCE_SSH
    for (src, dst), echecs in ssh_echecs.items():
        if echecs >= SEUILS_UEBA["ssh_brute"] or (verifier_auth_ssh(src) and echecs >= 5):
            anomalies.append({
                "type":        "BRUTE_FORCE_SSH",
                "src_ip":      src,
                "dst_ip":      dst,
                "valeur":      echecs,
                "seuil":       SEUILS_UEBA["ssh_brute"],
                "niveau":      "CRITIQUE",
                "mitre":       "T1110.001",
                "description": f"{src} -> {dst} : {echecs} tentatives SSH échouées"
            })

    # LATERAL_MOVEMENT
    for src, destinations in machines_par_ip.items():
        destinations_internes = {
            d for d in destinations
            if any(d.startswith(r) for r in RESEAUX_INTERNES)
            and d not in WHITELIST_ADMIN
        }
        nb_lat       = len(destinations_internes)
        seuil_lateral = SEUILS_UEBA.get("lateral_machines", 15)
        if nb_lat >= seuil_lateral and any(src.startswith(r) for r in RESEAUX_INTERNES):
            anomalies.append({
                "type":        "LATERAL_MOVEMENT",
                "src_ip":      src,
                "dst_ip":      ", ".join(list(destinations_internes)[:5]),
                "valeur":      nb_lat,
                "seuil":       seuil_lateral,
                "niveau":      "CRITIQUE",
                "mitre":       "T1021",
                "description": f"{src} a contacté {nb_lat} machines internes distinctes – mouvement latéral suspect (T1021)"
            })

    # EXFILTRATION
    for ip, total_bytes in bytes_ip.items():
        if (total_bytes >= SEUILS_UEBA.get("exfil_bytes", 10_000_000)
                and any(ip.startswith(r) for r in RESEAUX_INTERNES)
                and ip not in WHITELIST_ADMIN):
            anomalies.append({
                "type":        "EXFILTRATION",
                "src_ip":      ip,
                "dst_ip":      "externe",
                "valeur":      total_bytes,
                "seuil":       SEUILS_UEBA["exfil_bytes"],
                "niveau":      "CRITIQUE",
                "mitre":       "T1048",
                "description": f"{ip} a envoyé {total_bytes // 1_000_000} Mo vers l'extérieur – exfiltration possible (T1048)"
            })

    # FLOOD_CONNEXIONS
    seuil_flood = SEUILS_UEBA.get("flood_connexions", 800)
    for ip, nb_conn in total_conn_par_ip.items():
        if ip in WHITELIST_ADMIN:
            continue
        if nb_conn > seuil_flood:
            niv = "ELEVE" if nb_conn < 2000 else "CRITIQUE"
            anomalies.append({
                "type":        "FLOOD_CONNEXIONS",
                "src_ip":      ip,
                "dst_ip":      "multiple",
                "valeur":      nb_conn,
                "seuil":       seuil_flood,
                "niveau":      niv,
                "mitre":       "T1498",
                "description": f"{ip} a généré {nb_conn} connexions — Possible déni de service (T1498)"
            })

    return anomalies, len(toutes_ips)

def get_zeek():
    toutes = []
    for f in FICHIERS_ZEEK:
        if os.path.exists(f):
            conns = zeek_lire_conn_log(f, 5000)
            toutes.extend(conns)
            if conns:
                print(f"  [Zeek] {len(conns)} connexions depuis {f.split('/')[-1]}")
    if not toutes:
        print("  [Zeek] 0 connexions analysées")
        return [], 0
    print(f"  [Zeek] Total : {len(toutes)} connexions analysées")
    anomalies, n = zeek_analyser(toutes)
    print(f"  [Zeek] {len(anomalies)} anomalie(s) UEBA")
    return anomalies, n

# ================== FORMATAGE POUR MISTRAL ==================
def fmt_suricata(a):
    return (f"SOURCE: Suricata\nIP SRC: {a.get('src_ip','')}\nIP DST: {a.get('dest_ip','')}\n"
            f"SIGNATURE: {a.get('alert',{}).get('signature','')}\n"
            f"SEVERITE: {a.get('alert',{}).get('severity','')}\n")

def fmt_wazuh(a):
    return (f"SOURCE: Wazuh\nAGENT: {a.get('agent',{}).get('name','')} ({a.get('agent',{}).get('ip','')})\n"
            f"REGLE: {a.get('rule',{}).get('description','')}\nNIVEAU: {a.get('rule',{}).get('level','')}\n")

def fmt_zeek(a):
    atype = a.get('type', '')
    valeur = a.get('valeur', 'N/A')
    label_map = {
        "SCAN_PORTS":       "NOMBRE DE PORTS SCANNES",
        "BRUTE_FORCE_SSH":  "NOMBRE DE TENTATIVES SSH",
        "BRUTE_FORCE_RDP":  "NOMBRE DE TENTATIVES RDP",
        "LATERAL_MOVEMENT": "NOMBRE DE MACHINES INTERNES CONTACTEES",
        "EXFILTRATION":     "VOLUME EXFILTRE (octets)",
        "FLOOD_CONNEXIONS": "NOMBRE DE CONNEXIONS TOTAL",
        "ANOMALIE_ML_UEBA": "NOMBRE DE CONNEXIONS (ML)",
    }
    label_valeur = label_map.get(atype, "VALEUR")
    return (f"SOURCE: Zeek UEBA\nTYPE: {atype}\nIP SRC: {a['src_ip']}\n"
            f"IP DST: {a.get('dst_ip','')}\n{label_valeur}: {valeur}\n"
            f"MITRE: {a.get('mitre','')}\nDESCRIPTION: {a['description']}\n")

# ================== MISTRAL AVEC FALLBACK ==================
def mistral_analyser_avec_fallback(texte, ctx_rl=""):
    prompt = f"""Tu es un expert SOC Niveau 3. Analyse cette alerte et réponds STRICTEMENT avec ce format :

NIVEAU_RISQUE: [CRITIQUE / ELEVE / MOYEN / FAIBLE]
TYPE_ATTAQUE: [Ex: Brute Force SSH / Scan Nmap / Exfiltration de données / Déni de service / Mouvement latéral]
SOURCE_IP: [IP attaquant]
CIBLE_IP: [IP cible ou N/A]
TECHNIQUE_MITRE: [Ex: T1046, T1110.001, T1048, T1498, T1021]
ZERO_DAY: [OUI ou NON]
EXPLICATION: [1 seule phrase courte technique]

CARTOGRAPHIE RESEAU IMPORTANTE :
- Zone Interne Sure : 10.0.1.x (LAN), 10.0.2.x (DMZ), 10.0.3.x (SOC), 20.0.1.x (Management)
- Zone Externe (Attaquante) : toute IP non listée ci-dessus.

REGLES :
1. ZERO_DAY: Mettre "OUI" UNIQUEMENT si l'attaque est vraiment inédite (comportement jamais vu, sans signature connue).
   Pour les techniques bien identifiées (scan, brute force, DoS, mouvement latéral, exfiltration), mettre "NON".
2. Si scan de ports : 20-49 ports -> MOYEN, 50-99 -> ELEVE, >=100 -> CRITIQUE.
3. Si IP source est externe (non 10.0.x.x ni 20.0.1.x) -> risque plus élevé.
4. Pour les alertes Zeek UEBA de type SCAN_PORTS, BRUTE_FORCE_SSH, LATERAL_MOVEMENT, EXFILTRATION, FLOOD_CONNEXIONS, ZERO_DAY doit être "NON".

CONTEXTE RLHF :
{ctx_rl}

ALERTE A ANALYSER :
{texte}"""

    try:
        r = requests.post(OLLAMA_URL, json={
            "model":   OLLAMA_MODEL,
            "prompt":  prompt,
            "stream":  False,
            "options": {"temperature": 0.1, "num_predict": 150}
        }, timeout=30)
        if r.status_code == 200:
            return r.json().get("response", "")
        else:
            return f"Erreur HTTP {r.status_code}"
    except Exception as e:
        print(f"  [Mistral] Timeout ou erreur : {e} — activation du fallback")

        # --- Fallback pour Suricata (reconnaissance des signatures) ---
        texte_upper = texte.upper()
        if "ET SCAN" in texte_upper or ("SOURCE: SURICATA" in texte_upper):
            if "BRUTEFORCE" in texte_upper or "LIBSSH" in texte_upper or "BRUTE FORCE" in texte_upper:
                return """NIVEAU_RISQUE: CRITIQUE
TYPE_ATTAQUE: Force brute SSH
TECHNIQUE_MITRE: T1110.001
ZERO_DAY: NON
EXPLICATION: Attaque par force brute SSH détectée par Suricata (T1110.001)."""
            elif "POTENTIAL SSH SCAN" in texte_upper or "SSH SCAN" in texte_upper:
                return """NIVEAU_RISQUE: MOYEN
TYPE_ATTAQUE: Scan SSH
TECHNIQUE_MITRE: T1046
ZERO_DAY: NON
EXPLICATION: Scan de ports SSH détecté par Suricata (T1046)."""
            elif "MYSQL" in texte_upper or "POSTGRESQL" in texte_upper or "PORT" in texte_upper:
                return """NIVEAU_RISQUE: MOYEN
TYPE_ATTAQUE: Scan de ports
TECHNIQUE_MITRE: T1046
ZERO_DAY: NON
EXPLICATION: Scan de ports détecté par Suricata (T1046)."""
            elif "EXPLOIT" in texte_upper or "SHELLCODE" in texte_upper or "OVERFLOW" in texte_upper:
                return """NIVEAU_RISQUE: CRITIQUE
TYPE_ATTAQUE: Tentative d'exploitation
TECHNIQUE_MITRE: T1203
ZERO_DAY: NON
EXPLICATION: Tentative d'exploitation détectée par Suricata (T1203)."""
            else:
                return """NIVEAU_RISQUE: MOYEN
TYPE_ATTAQUE: Activité réseau suspecte
TECHNIQUE_MITRE: T1046
ZERO_DAY: NON
EXPLICATION: Activité réseau suspecte détectée par Suricata."""

        # --- Fallback pour Zeek ---
        if "SCAN_PORTS" in texte or "scanné" in texte:
            match    = re.search(r'(\d+) ports?', texte)
            nb_ports = int(match.group(1)) if match else 29
            if nb_ports >= 100:
                niveau = "CRITIQUE"
            elif nb_ports >= 50:
                niveau = "ELEVE"
            else:
                niveau = "MOYEN"
            return f"""NIVEAU_RISQUE: {niveau}
TYPE_ATTAQUE: Scan de ports (reconnaissance)
TECHNIQUE_MITRE: T1046
ZERO_DAY: NON
EXPLICATION: {nb_ports} ports scannés depuis l'IP source – activité de reconnaissance réseau connue."""

        elif "FLOOD_CONNEXIONS" in texte or "Possible déni de service" in texte:
            match   = re.search(r'(\d+) connexions', texte)
            nb_conn = int(match.group(1)) if match else 5000
            niveau  = "CRITIQUE" if nb_conn >= 2000 else "ELEVE"
            return f"""NIVEAU_RISQUE: {niveau}
TYPE_ATTAQUE: Déni de service (Flood SYN)
TECHNIQUE_MITRE: T1498
ZERO_DAY: NON
EXPLICATION: {nb_conn} connexions générées en un cycle – attaque par déni de service (DoS) détectée."""

        elif "BRUTE_FORCE_SSH" in texte or "tentatives SSH" in texte:
            match = re.search(r'(\d+) tentatives?', texte)
            nb    = int(match.group(1)) if match else 60
            return f"""NIVEAU_RISQUE: CRITIQUE
TYPE_ATTAQUE: Force brute SSH
TECHNIQUE_MITRE: T1110.001
ZERO_DAY: NON
EXPLICATION: {nb} tentatives de connexion SSH échouées – attaque par force brute connue."""

        elif "LATERAL_MOVEMENT" in texte or "mouvement latéral" in texte:
            match       = re.search(r'(\d+) machines? internes?', texte)
            nb_machines = int(match.group(1)) if match else 3
            niveau = "CRITIQUE" if nb_machines >= 15 else "ELEVE"
            return f"""NIVEAU_RISQUE: {niveau}
TYPE_ATTAQUE: Mouvement latéral (Lateral Movement)
TECHNIQUE_MITRE: T1021
ZERO_DAY: NON
EXPLICATION: {nb_machines} machines internes distinctes contactées – activité de propagation latérale suspecte (T1021)."""

        elif "EXFILTRATION" in texte or "exfiltration" in texte:
            match = re.search(r'(\d+) Mo', texte)
            nb_mo = int(match.group(1)) if match else 10
            return f"""NIVEAU_RISQUE: CRITIQUE
TYPE_ATTAQUE: Exfiltration de données
TECHNIQUE_MITRE: T1048
ZERO_DAY: NON
EXPLICATION: {nb_mo} Mo de données envoyées vers l'extérieur – exfiltration suspecte (T1048)."""

        else:
            return """NIVEAU_RISQUE: MOYEN
TYPE_ATTAQUE: Anomalie comportementale
TECHNIQUE_MITRE: N/A
ZERO_DAY: OUI
EXPLICATION: Comportement anormal détecté par Zeek UEBA, non associé à une signature connue."""

def extraire_niveau(analyse):
    a = analyse.upper().replace("É", "E").replace("ÉLEVÉ", "ELEVE")
    if "CRITIQUE" in a:
        return "CRITIQUE"
    if "ELEVE" in a:
        return "ELEVE"
    if "MOYEN" in a:
        return "MOYEN"
    return "FAIBLE"

def est_zero_day(analyse, source, type_anomalie=""):
    # Suricata = signature connue, JAMAIS Zero-Day (priorité absolue)
    if source == "suricata":
        return False
    # Seul ANOMALIE_ML_UEBA est potentiellement Zero-Day
    if type_anomalie == "ANOMALIE_ML_UEBA":
        return True
    # Si Mistral a explicitement dit OUI (Wazuh ou inconnu)
    if "ZERO_DAY:OUI" in analyse.upper().replace(" ", ""):
        return True
    # Pour les autres types Zeek (techniques connues) -> NON
    return False

def extraire_mitre(analyse):
    for l in analyse.split('\n'):
        if "TECHNIQUE_MITRE:" in l:
            return l.split(":", 1)[1].strip()
    return "N/A"

def extraire_explication(analyse):
    for l in analyse.split('\n'):
        if "EXPLICATION:" in l:
            return l.split(":", 1)[1].strip()
    return "Analyse en cours..."

# ================== PFSENSE BLOCAGE ==================
def bloquer_ip_pfsense(src_ip, niveau, raison=""):
    if src_ip in WHITELIST_ADMIN:
        print(f"  [pfSense] IP {src_ip} en whitelist -> non bloquée")
        return False
    if src_ip in IPS_BLOQUEES:
        print(f"  [pfSense] IP {src_ip} déjà bloquée")
        return False
    if not src_ip or src_ip in ("N/A", "multiple", ""):
        return False

    headers = {
        "X-API-Key":    PFSENSE_API_KEY,
        "Content-Type": "application/json"
    }

    try:
        r = requests.get(
            f"{PFSENSE_URL}/api/v2/firewall/aliases",
            headers=headers, verify=False, timeout=5
        )
        alias_id           = None
        adresses_actuelles = []
        if r.status_code == 200:
            for a in r.json().get("data", []):
                if a.get("name") == PFSENSE_ALIAS:
                    alias_id           = a.get("id")
                    adresses_actuelles = a.get("address", [])
                    break

        if alias_id is None:
            payload_alias = {
                "name":    PFSENSE_ALIAS,
                "type":    "host",
                "descr":   "IPs bloquées automatiquement par NDR-Agent PFE 2026",
                "address": [src_ip],
                "detail":  [f"Bloqué auto - {raison} - {datetime.utcnow().strftime('%Y-%m-%d %H:%M')}"]
            }
            rc = requests.post(
                f"{PFSENSE_URL}/api/v2/firewall/alias",
                headers=headers, json=payload_alias,
                verify=False, timeout=5
            )
            if rc.status_code in [200, 201]:
                print(f"  [pfSense] Alias '{PFSENSE_ALIAS}' créé avec {src_ip}")
            else:
                print(f"  [pfSense] Erreur création alias : {rc.status_code} - {rc.text[:100]}")
                return False
        else:
            if src_ip not in adresses_actuelles:
                nouvelles_adresses = adresses_actuelles + [src_ip]
                nouveaux_details   = [f"Bloqué auto"] * len(nouvelles_adresses)
                payload_update = {
                    "id":      alias_id,
                    "address": nouvelles_adresses,
                    "detail":  nouveaux_details
                }
                ru = requests.patch(
                    f"{PFSENSE_URL}/api/v2/firewall/alias",
                    headers=headers, json=payload_update,
                    verify=False, timeout=5
                )
                if ru.status_code in [200, 201]:
                    print(f"  [pfSense] IP {src_ip} ajoutée à l'alias '{PFSENSE_ALIAS}'")
                else:
                    print(f"  [pfSense] Erreur ajout IP : {ru.status_code} - {ru.text[:100]}")
                    return False

        requests.post(
            f"{PFSENSE_URL}/api/v2/firewall/apply",
            headers=headers, verify=False, timeout=5
        )

        IPS_BLOQUEES.add(src_ip)
        sauvegarder_ips_bloquees()
        print(f"  [pfSense] ✅ BLOCAGE EFFECTIF : {src_ip} | Niveau: {niveau} | Raison: {raison}")

        with open(f"{LOG_DIR}/ips_bloquees.log", "a") as f:
            f.write(json.dumps({
                "timestamp": datetime.utcnow().isoformat(),
                "ip":        src_ip,
                "niveau":    niveau,
                "raison":    raison
            }) + "\n")

        return True

    except Exception as e:
        print(f"  [pfSense] Exception blocage : {e}")
        return False

# ================== NOTIFICATIONS ==================
def thehive_ticket(niveau, resume, src_ip, analyse, source, zero_day, mitre):
    tags = ["NDR-Intelligent", source, f"Niveau-{niveau}", "PFE-2026"]
    if zero_day:
        tags.append("ZERO-DAY")
    if mitre != "N/A":
        tags.append(mitre)
    sev = {"CRITIQUE": 4, "ELEVE": 3, "MOYEN": 2, "FAIBLE": 1}.get(niveau, 1)
    payload = {
        "title":       f"[{niveau}] {resume[:50]}",
        "description": analyse,
        "severity":    sev,
        "tags":        tags,
        "status":      "New",
        "type":        "alert",
        "source":      "NDR-Agent-PFE",
        "sourceRef":   f"NDR-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}-{src_ip.replace('.', '-')}"
    }
    try:
        r = requests.post(f"{THEHIVE_URL}/api/v1/alert", json=payload,
                          headers={"Authorization": f"Bearer {THEHIVE_API_KEY}",
                                   "Content-Type": "application/json"},
                          timeout=5)
        if r.status_code in [200, 201]:
            tid = r.json().get("_id", "?")
            print(f"  [TheHive] Ticket créé - ID: {tid} | Niveau: {niveau}")
            return tid
        else:
            print(f"  [TheHive] ERREUR {r.status_code} : {r.text[:200]}")
            return None
    except Exception as e:
        print(f"  [TheHive] Exception : {e}")
        return None

def telegram_alerte(niveau, explication, src_ip, dst_ip, zero_day, source, mitre):
    if niveau not in ["CRITIQUE", "ELEVE"]:
        return False
    emoji = "🔴" if niveau == "CRITIQUE" else "🟠"
    msg = (f"{emoji} ALERTE NDR\nNiveau: {niveau}\nSource: {source}\n"
           f"Attaquant: {src_ip}\nCible: {dst_ip}\n"
           f"MITRE: {mitre}\nZero-Day: {'OUI' if zero_day else 'NON'}\n"
           f"Detail: {explication[:200]}")
    try:
        r = requests.post(f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
                          json={"chat_id": TELEGRAM_CHAT_ID, "text": msg}, timeout=5)
        if r.status_code == 200:
            print(f"  [Telegram] Alerte {niveau} envoyée")
            return True
        else:
            print(f"  [Telegram] ERREUR {r.status_code}")
            return False
    except Exception as e:
        print(f"  [Telegram] Exception : {e}")
        return False

# ================== ORCHESTRATEUR ==================
def orchestrateur():
    memoire = charger_memoire()
    ctx_rl  = construire_contexte_rl(memoire)
    etat_wu = charger_warmup()

    print(f"\n[{datetime.utcnow().strftime('%H:%M:%S')}] -- Nouveau cycle d'analyse --")
    if memoire.get("regles_apprises"):
        print(f"  [RLHF] {len(memoire['regles_apprises'])} règles actives (précision: {memoire.get('precision_pct', 0.0)}%)")

    print("\n[Agent 1 - Analyse Comportementale]")
    print("Source A : Suricata...")
    print("Source B : Wazuh...")
    alertes_suricata, alertes_wazuh = get_suricata_et_wazuh(nb=3)
    print(f"Suricata : {len(alertes_suricata)} nouvelle(s)")
    print(f"Wazuh    : {len(alertes_wazuh)} nouvelle(s)")

    print("Source C : Zeek UEBA...")
    anomalies_zeek, nb_ips_ml = get_zeek()

    toutes = ([("suricata", a) for a in alertes_suricata] +
              [("wazuh",    a) for a in alertes_wazuh] +
              [("zeek",     a) for a in anomalies_zeek])

    if not toutes:
        print("\nAucune nouvelle alerte ce cycle")
        incrementer_warmup()
        return

    print(f"\nTotal : {len(toutes)} alerte(s) à traiter\n")

    for source, alerte in toutes:
        if source == "zeek":
            atype  = alerte['type']
            resume = alerte['description']
            src_ip = alerte['src_ip']
            dst_ip = alerte.get('dst_ip', 'multiple')
            texte  = fmt_zeek(alerte)
            if filtre_zeek_anomalie(alerte, etat_wu["warmup_termine"], nb_ips_ml):
                print(f"[ZEEK] Alerte ignorée (warmup) : {resume[:50]}")
                continue
            print(f"[ZEEK] {resume[:80]}")

        elif source == "suricata":
            atype  = "SURICATA_IDS"
            resume = alerte.get('alert', {}).get('signature', '')
            src_ip = alerte.get('src_ip', '')
            dst_ip = alerte.get('dest_ip', '')
            texte  = fmt_suricata(alerte)
            print(f"[SURICATA] {resume[:80]}...")
            filt = filtre_reduction_faux_positifs(alerte, resume)
            if filt in ["IGNORER", "FAIBLE"]:
                # On ne print pas "IGNORER" pour les sévérités ≥ 2 sans mot-clé
                if filt == "IGNORER":
                    # Ne rien afficher (silencieux)
                    pass
                else:
                    print("  [Suricata] Filtre -> ignore/faible\n")
                continue

        else:  # wazuh
            atype       = "WAZUH_SIEM"
            resume      = alerte.get('rule', {}).get('description', 'Alerte Wazuh')
            src_ip_raw  = alerte.get('agent', {}).get('ip', 'N/A')
            if est_ipv6_local(src_ip_raw):
                src_ip = alerte.get('agent', {}).get('name', 'wazuh-agent')
            else:
                src_ip = src_ip_raw
            dst_ip = "N/A"
            texte  = fmt_wazuh(alerte)
            print(f"[WAZUH] {resume[:80]}...")

        print("  [Agent 2 - Mistral 7B analyse...]")
        analyse        = mistral_analyser_avec_fallback(texte, ctx_rl)
        niveau_mistral = extraire_niveau(analyse)
        zd     = est_zero_day(analyse, source, alerte.get("type", "") if source == "zeek" else "")
        mitre  = extraire_mitre(analyse)
        explic = extraire_explication(analyse)

        if source == "zeek":
            niveau_zeek = alerte.get("niveau", "FAIBLE")
            nz  = niveau_zeek.replace("É", "E").upper()
            nm  = niveau_mistral.replace("É", "E").upper()
            idx_z = NIVEAUX_ORDRE.index(nz) if nz in NIVEAUX_ORDRE else 0
            idx_m = NIVEAUX_ORDRE.index(nm) if nm in NIVEAUX_ORDRE else 0
            niveau = NIVEAUX_ORDRE[max(idx_z, idx_m)]
            if niveau != niveau_mistral:
                print(f"  [Niveau] Zeek={niveau_zeek} | Mistral={niveau_mistral} -> Retenu: {niveau}")
        else:
            niveau = niveau_mistral

        print(f"  [Agent 3 - Triage : {niveau}]")

        labels = {"CRITIQUE": "CRITIQUE - Menace sérieuse détectée !",
                  "ELEVE":    "ELEVE - Activité suspecte détectée !",
                  "MOYEN":    "MOYEN - Investigation recommandée",
                  "FAIBLE":   "FAIBLE - Information enregistrée"}
        print(labels.get(niveau, f"{niveau} - Alerte"))

        print("\n============================================================")
        print(f"RAPPORT TRIAGE NDR  |  {datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%S')}")
        print(f"Source    : {source.upper()}")
        print(f"Alerte    : {resume}")
        print(f"Niveau    : {niveau}")
        print(f"Zero-Day  : {'OUI' if zd else 'NON'}")
        print(f"MITRE     : {mitre}")
        print(f"IP Source : {src_ip}")
        print(f"IP Cible  : {dst_ip}")
        print("------------------------------------------------------------")
        print(analyse.strip() if analyse else "Erreur ou analyse non retournée par Mistral.")
        print("============================================================\n")

        # Notifications
        thehive_ticket(niveau, resume, src_ip, analyse, source.upper(), zd, mitre)
        if niveau in ["CRITIQUE", "ELEVE"]:
            telegram_alerte(niveau, explic, src_ip, dst_ip, zd, source.upper(), mitre)

        # Blocage automatique pfSense
        if niveau in ["CRITIQUE", "ELEVE"]:
            bloquer_ip_pfsense(
                src_ip=src_ip,
                niveau=niveau,
                raison=f"{source.upper()} - {resume[:40]}"
            )

        # RLHF interactif
        if niveau in ["CRITIQUE", "ELEVE"]:
            try:
                choix = input("  [RLHF] 1: CORRECT | 2: FAUX POSITIF : ").strip()
                if choix == "1":
                    appliquer_feedback_rl(resume, atype, niveau, niveau, memoire)
                elif choix == "2":
                    corr = input("  Niveau réel (FAIBLE/MOYEN) : ").strip().upper()
                    if corr not in ["FAIBLE", "MOYEN"]:
                        corr = "FAIBLE"
                    appliquer_feedback_rl(resume, atype, niveau, corr, memoire)
                else:
                    print("  [RLHF] Ignoré")
            except KeyboardInterrupt:
                print("\n  [RLHF] Ignoré")
            except Exception as e:
                print(f"  [RLHF] Erreur : {e}")

    incrementer_warmup()

# ================== MAIN ==================
def main():
    print("[1/2] Vérification Ollama...")
    try:
        requests.get("http://localhost:11434", timeout=5)
        print("      OK - Ollama actif")
    except:
        print("      ERREUR - Ollama ne répond pas")
        return

    print("[2/2] Vérification OpenSearch...")
    try:
        requests.get(OPENSEARCH_URL, auth=(OPENSEARCH_USER, OPENSEARCH_PASS), verify=False, timeout=5)
        print("      OK - OpenSearch actif")
    except:
        print("      ERREUR - OpenSearch ne répond pas")
        return

    global IPS_BLOQUEES
    IPS_BLOQUEES = charger_ips_bloquees()
    if IPS_BLOQUEES:
        print(f"  [{len(IPS_BLOQUEES)} IP(s) déjà bloquées chargées depuis session précédente]")

    print("\nSystème prêt - cycle toutes les 60 secondes")
    print("Ctrl+C pour arrêter\n")

    while True:
        try:
            orchestrateur()
            print("\nProchain cycle dans 60s...\n")
            time.sleep(60)
        except KeyboardInterrupt:
            print("\nArrêt demandé.")
            break
        except Exception as e:
            print(f"Erreur inattendue : {e}")
            traceback.print_exc()
            time.sleep(10)

if __name__ == "__main__":
    main()