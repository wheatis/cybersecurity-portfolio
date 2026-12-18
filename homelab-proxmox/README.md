# Homelab d'infrastructure sécurisée : Proxmox, OPNsense, Wazuh

Infrastructure complète montée sur un ancien PC pour mettre en pratique l'administration systèmes et réseaux avec une approche sécurité : segmentation réseau, accès d'administration par VPN, durcissement, supervision, SIEM et sauvegardes testées.

Chaque étape a été documentée au fil de l'eau (configuration, choix techniques, problèmes rencontrés et leur résolution).

---

## Architecture

```mermaid
flowchart LR
    PC["PC d'administration"] -- "VPN WireGuard" --> FW
    BOX["Box / réseau domestique<br/>192.168.1.0/24<br/>(joue le rôle d'Internet)"] --- FW

    subgraph PVE["Hyperviseur Proxmox VE"]
        FW{{"Pare-feu OPNsense"}}
        subgraph LAN["LAN 10.10.10.0/24"]
            KUMA["Uptime Kuma<br/>(LXC + Docker)"]
            WAZUH["Wazuh SIEM<br/>(VM)"]
        end
        subgraph DMZ["DMZ 10.10.20.0/24"]
            WEB["Serveur web Nginx<br/>(LXC durci)"]
        end
        FW --- LAN
        FW --- DMZ
    end

    WEB -. "logs agent (1514-1515)" .-> WAZUH
```

| Zone | Réseau | Bridge Proxmox | Machines |
|---|---|---|---|
| WAN (réseau domestique) | 192.168.1.0/24 | vmbr0 (carte physique) | Proxmox, interface WAN d'OPNsense |
| LAN (outils internes) | 10.10.10.0/24 | vmbr1 (virtuel) | Uptime Kuma (.20), Wazuh (.30) |
| DMZ (services exposés) | 10.10.20.0/24 | vmbr2 (virtuel) | Serveur web (.10) |
| VPN d'administration | 10.10.99.0/24 | tunnel WireGuard | Poste d'administration |

Le LAN et la DMZ sont des switchs purement virtuels : la seule façon d'en sortir est de traverser OPNsense.

---

## Composants

| Machine | Type | Rôle |
|---|---|---|
| OPNsense | VM | Pare-feu, routage entre les zones, DNS, DHCP, serveur VPN WireGuard |
| web-dmz | Conteneur LXC non privilégié | Serveur web Nginx exposé, durci |
| monitoring | Conteneur LXC + Docker | Uptime Kuma : disponibilité des services, alertes Discord |
| wazuh | VM Ubuntu Server 24.04 | SIEM Wazuh 4.14 tout-en-un (manager, indexer, dashboard) |

**Choix VM ou conteneur :** les services légers tournent en conteneurs LXC pour économiser la RAM (8 Go au total). Wazuh tourne en VM, car son indexer doit modifier un paramètre du noyau, ce qu'un conteneur (qui partage le noyau de l'hôte) ne permet pas.

---

## Sécurité

### Segmentation et règles de pare-feu

Les règles suivent le principe du moindre privilège, avec une logique « première règle qui correspond » : les exceptions précises d'abord, puis les interdictions, puis les sorties autorisées.

**Règles DMZ :**

| # | Action | Source | Destination | Port | Rôle |
|---|---|---|---|---|---|
| 1 | Pass | DMZ | Pare-feu | 53 | DNS |
| 2 | Pass | web-dmz | Wazuh | 1514-1515 | Envoi des logs au SIEM (seul flux autorisé vers le LAN) |
| 3 | Block + log | DMZ | LAN | * | Isolation du LAN |
| 4 | Block + log | DMZ | Réseau domestique | * | Isolation du réseau maison |
| 5 | Block + log | DMZ | Pare-feu | * | Pas d'accès à l'administration |
| 6-8 | Pass | DMZ | Internet | 80, 443, 123 | Mises à jour et heure |

Un serveur web compromis ne peut joindre qu'une seule machine interne, sur deux ports. Les blocages sont en mode *Block* (silencieux) plutôt que *Reject*, pour ne rien révéler à un attaquant.

**Règles LAN :** le réseau domestique est interdit depuis le LAN, sauf la sonde de supervision vers l'interface Proxmox. Test : depuis le LAN, la box ne répond plus (100 % de pertes), alors qu'Internet et la supervision fonctionnent toujours.

### Accès d'administration

- L'administration d'OPNsense, du LAN et de la DMZ passe uniquement par un **VPN WireGuard**. La règle d'accès provisoire depuis le WAN a été supprimée.
- Authentification du VPN par paire de clés, avec du split tunneling : seuls les réseaux du lab passent dans le tunnel.

### Durcissement des serveurs

- SSH par clé uniquement (ed25519 avec passphrase), connexion root interdite, utilisateur autorisé explicite (`AllowUsers`).
- Pare-feu local **ufw** sur chaque serveur, en plus d'OPNsense, en défense en profondeur : deux machines du même LAN se parlent sans traverser OPNsense.
- **fail2ban** sur le serveur exposé, mises à jour de sécurité automatiques (`unattended-upgrades`).

---

## Supervision et détection

### Uptime Kuma (disponibilité)

Une sonde par couche, pour savoir tout de suite où chercher en cas de panne :

| Sonde | Type | Vérifie |
|---|---|---|
| Site web DMZ | HTTP | Le service Nginx |
| SSH serveur web | TCP 22 | L'accès d'administration |
| OPNsense | Ping | Le réseau |
| Proxmox | HTTPS | L'hyperviseur |

Alertes envoyées sur Discord. Test de panne : arrêt de Nginx → alerte `DOWN (ECONNREFUSED)` pendant que la sonde SSH reste verte (machine joignable, service arrêté) → relance → alerte `UP`.

### Wazuh (SIEM)

- Installation tout-en-un, avec les composants reliés entre eux en TLS.
- Agent déployé sur le serveur web en DMZ, qui envoie ses logs à travers le pare-feu par le seul flux autorisé.
- **Surveillance d'intégrité (FIM) en temps réel** sur `/var/www/html`.

**Scénario testé : défacement discret.** Ajout d'un commentaire HTML invisible dans la page d'accueil. Le site paraît inchangé pour un visiteur, mais Wazuh lève immédiatement une alerte *Integrity checksum changed* avec :
- le diff exact du contenu ajouté ;
- les empreintes MD5 / SHA-256 avant et après ;
- l'heure de modification à la seconde ;
- le classement MITRE ATT&CK **T1565.001, Stored Data Manipulation** (tactique *Impact*).

**Détection de vulnérabilités :** l'inventaire des paquets du serveur web remonte bien, mais aucune vulnérabilité n'est évaluée. En creusant, la cause est apparue : le conteneur tourne sous Ubuntu 26.04, que la version de Wazuh utilisée ne couvre pas encore. Conclusion retenue : **une absence d'alerte n'est pas une preuve d'absence de risque**, il faut vérifier ce que l'outil sait réellement évaluer.

---

## Sauvegardes et restauration

- Sauvegarde planifiée chaque jour de toutes les machines, en mode *Snapshot* (sans arrêt des services), compression ZSTD, rétention des 3 dernières.
- **Test de restauration :** le serveur web a été restauré sous un autre identifiant, avec une nouvelle adresse MAC et le réseau déconnecté pour éviter un conflit d'IP avec le serveur en production. Page web, configuration SSH durcie et service Nginx retrouvés à l'identique, puis copie supprimée.
- **Constat :** la sauvegarde contenait aussi la modification du test de défacement. Une sauvegarde copie l'état exact de la machine, compromission comprise : il faut une rétention suffisante et restaurer un point antérieur à l'intrusion, daté grâce au SIEM.

---

## Problèmes rencontrés et résolution

| Problème | Cause | Résolution |
|---|---|---|
| Interface d'OPNsense injoignable depuis le WAN dès l'activation du pare-feu | Le *reply-to* renvoyait les réponses vers la passerelle au lieu du client, situé dans le même sous-réseau | Désactivation du reply-to, cause confirmée par un contre-test |
| Tunnel VPN tombé après le passage du WAN en IP fixe | L'*Endpoint* du client pointait encore vers l'ancienne IP | Mise à jour de l'Endpoint |
| Règle sans effet | Placée sous une règle de blocage (première règle qui correspond) | Réordonnancement des règles |
| Aucune vulnérabilité remontée | OS du conteneur non couvert par l'outil | Limite identifiée et documentée |

---

## Limites et améliorations prévues

- **Sauvegardes sur le même disque que les machines :** elles protègent contre les erreurs et les rançongiciels dans les VMs, pas contre la panne du disque. Prévu : une copie externe (règle 3-2-1).
- **Filtrage en sortie du LAN partiel :** remplacer la règle par défaut « LAN vers tout » par une liste de flux autorisés.
- Mot de passe d'enrôlement pour les agents Wazuh, et double authentification (TOTP) sur Proxmox.
- Automatisation du déploiement (Ansible) et envoi des logs d'OPNsense vers Wazuh.

---

## Compétences mobilisées

Virtualisation (Proxmox, VM, LXC) · Pare-feu et segmentation (OPNsense, DMZ) · Adressage et sous-réseaux · NAT, DNS, DHCP · VPN WireGuard · Linux (Ubuntu Server, Debian) · Durcissement SSH, ufw, fail2ban · Nginx · Docker · Supervision (Uptime Kuma) · SIEM (Wazuh, FIM, MITRE ATT&CK) · Sauvegarde et restauration · Diagnostic méthodique · Documentation
